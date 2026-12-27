/-
The vocabulary of the mailbox (m2-mailbox design "Capability model", D1–D11): entries over receipts,
volatile leases, refusal receipts, the operations and their replies.

First-order types only, so every value serializes to JSON one-to-one and `cz-mailbox` can mirror it.
Verified module: imports `Credenza.Authz.Types` (Init only).
-/
import Credenza.Authz.Types

namespace Credenza.Mailbox
open Credenza.Authz

/-- A message entry, or the timeout of the request with hash `request` (D6). -/
inductive Kind
  | message
  | timedOut (request : Hash)
  deriving DecidableEq, Repr

/-- The retention the entry's protocol type declares; owner-custody entries on the relay are
handled by opacity and `unfetchedTtl` instead (D11). -/
inductive Retention
  | forever
  /-- The payload is deleted by the first tick at node time `t ≥ expiresAt`. -/
  | ttl (expiresAt : Time)
  | untilAck
  deriving DecidableEq, Repr

structure Entry where
  /-- The transaction number that wrote it (D1). -/
  seq : Nat
  hash : Hash
  kind : Kind
  sender : Vid
  /-- Protocol, path, author, recipient, parent; `addedAt` is the arrival node time. -/
  record : Record
  custody : Custody
  /-- Sealed payload with an envelope receipt only: owner custody on the relay. -/
  isOpaque : Bool
  retention : Retention
  /-- The reply deadline of a request, in node time. -/
  deadline : Option Time
  acked : Bool
  /-- The payload blob is still stored. -/
  blob : Bool
  deriving DecidableEq, Repr

/-- A volatile lease on the entry with hash `hash` (D7): never part of history. `grant` is the grant
it was claimed under, `none` for the owner. -/
structure Lease where
  hash : Hash
  holder : Vid
  expires : Time
  grant : Option Hash
  deriving DecidableEq, Repr

/-- The pull filter (D5): at most one protocol and at most one sender; `{}` matches every entry.
`Authz.Filter` is the grant filter, a different thing. -/
structure PullFilter where
  protocol : Option Hash := none
  sender : Option Vid := none
  deriving DecidableEq, Repr

/-- A refusal receipt, outside the mailbox sequence (D6). -/
structure Refusal where
  hash : Hash
  stage : Stage
  rule : String
  «at» : Time
  deriving DecidableEq, Repr

structure Box where
  owner : Vid
  host : Host
  /-- The last transaction number the box wrote. -/
  last : Nat
  /-- The node time of that write. -/
  lastAt : Time
  /-- The policy cap on lease durations. -/
  maxLease : Time
  /-- The relay setting after which unacked opaque payloads are deleted (D11). -/
  unfetchedTtl : Time
  /-- In sequence order. -/
  entries : List Entry
  /-- Volatile: never part of history. -/
  leases : List Lease
  /-- Refusal receipts, outside the sequence. -/
  refused : List Refusal
  deriving DecidableEq, Repr

/-- An arrival as ingest hands it over: the routed outcome comes from `route` (m0-authz-model). -/
structure Arrival where
  hash : Hash
  sender : Vid
  record : Record
  custody : Custody
  retention : Retention
  deadline : Option Time
  /-- The request this message replies to (its parent record), if it is a reply. -/
  replyTo : Option Hash
  outcome : Outcome
  deriving DecidableEq, Repr

inductive AckTarget
  | one (h : Hash)
  | upTo (seq : Nat)
  deriving DecidableEq, Repr

inductive Op
  | arrive (tx : Nat) (t : Time) (a : Arrival)
  | pull (who : Vid) (g : Option Grant) (cursor : Nat) (f : PullFilter) (limit : Nat) (t : Time)
  | ack (who : Vid) (g : Option Grant) (target : AckTarget) (t : Time)
  | claim (who : Vid) (g : Option Grant) (h : Hash) (dur : Time) (t : Time)
  | release (who : Vid) (h : Hash) (t : Time)
  /-- Expires ttl and unfetched opaque payloads, then times out the earliest expired, unanswered
  request, if any. -/
  | tick (tx : Nat) (t : Time)
  deriving DecidableEq, Repr

inductive Reply
  | appended (seq : Nat)
  | existing (seq : Nat)
  | refused (stage : Stage) (rule : String)
  | entries (es : List Entry)
  | acked (n : Nat)
  | leased (expires : Time)
  | released
  | idle
  | error (rule : String)
  deriving DecidableEq, Repr

end Credenza.Mailbox
