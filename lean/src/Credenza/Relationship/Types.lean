/-
The vocabulary of the relationship machine (m2-relay-relationships design "Capability model",
D10–D14): the owner's relationship book, the events that step it and the receipts it writes.

First-order types only, so every value serializes to JSON one-to-one and `cz-relationship` can
mirror it. Verified module: imports `Credenza.Authz.Types` (Init only).
-/
import Credenza.Authz.Types

namespace Credenza.Relationship
open Credenza.Authz

/-- The relationship state of one peer in the owner's book; `none` when the peer has no entry. -/
inductive RState | none | requested | pending | accepted | declined | cancelled
  deriving DecidableEq, Repr

/-- The owner's acceptance mode for inbound requests, set by policy. -/
inductive Mode
  | auto
  /-- Accept only on a verified presentation that satisfies the named predicate. -/
  | vpGated (pred : String)
  | ownerApproved
  deriving DecidableEq, Repr

/-- The host `step` runs on, or who approves: an owner device or the relay's node (D11). -/
inductive Actor | owner | node
  deriving DecidableEq, Repr

/-- What reaches the book. `recv*` events are control messages from the peer; `authOk` is the
verification of the peer's TSP signature at node time, `vpOk` the verification of an attached
presentation against the mode's predicate (`none`: no presentation), `outer` the outer VID of a
nested (pairwise) request (D13). -/
inductive Event
  /-- Outbound request, by the owner. -/
  | request (peer : Vid)
  | recvRequest (peer : Vid) (authOk : Bool) (vpOk : Option Bool) (outer : Option Vid)
  | recvAccept (peer : Vid) (authOk : Bool)
  | approve (peer : Vid) (by_ : Actor)
  /-- By the owner. -/
  | decline (peer : Vid)
  | recvCancel (peer : Vid) (authOk : Bool)
  /-- By the owner. -/
  | cancel (peer : Vid)
  | block (peer : Vid)
  | unblock (peer : Vid)
  deriving DecidableEq, Repr

structure Entry where
  state : RState
  /-- Node time of the transition into `state`. -/
  since : Time
  /-- Node time of the decline, while `state = declined`. -/
  declinedAt : Option Time
  /-- The outer VID of a nested (pairwise) relationship. -/
  outer : Option Vid
  deriving DecidableEq, Repr

/-- The owner's relationship book, kept under the system protocol `credenza:relationships` (D10). -/
structure Book where
  owner : Vid
  entries : List (Vid × Entry)
  blocked : List Vid
  mode : Mode
  /-- The owner delegated relationship acceptance to the node (D11). -/
  nodeMayAccept : Bool
  /-- How long a declined peer waits before a new request is heard, in node time (D12). -/
  cooldown : Time
  deriving DecidableEq, Repr

inductive Result
  /-- The event was applied; the peer's state afterwards. -/
  | applied (s : RState)
  /-- The book is unchanged; the rule that ignored the event. -/
  | ignored (rule : String)
  deriving DecidableEq, Repr

/-- One receipt per event, written to the owner file at node time (never forgotten). -/
structure Receipt where
  peer : Vid
  «at» : Time
  result : Result
  deriving DecidableEq, Repr

end Credenza.Relationship
